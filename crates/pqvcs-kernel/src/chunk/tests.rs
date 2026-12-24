use super::*;
use crate::store::MemoryStore;

const MIB: usize = 1 << 20;

/// Deterministic filler: SHA-384 in counter mode.
fn filler(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut i: u64 = 0;
    while out.len() < len {
        out.extend(HashAlgorithm::Sha384.digest(&i.to_be_bytes()));
        i += 1;
    }
    out.truncate(len);
    out
}

fn manifest_of(store: &MemoryStore, id: &ObjectId) -> FileManifest {
    FileManifest::decode(&store.get(id).unwrap()).unwrap()
}

#[test]
fn defaults_match_requirement_4_1() {
    let p = ChunkerParams::default();
    assert_eq!(
        (p.min, p.avg, p.max, p.normalization),
        (65_536, 262_144, 1_048_576, 1)
    );
    p.validate().unwrap();
    assert_eq!(CHUNK_THRESHOLD, 1_048_576);
}

#[test]
fn invalid_params_are_rejected() {
    let d = ChunkerParams::default();
    for bad in [
        ChunkerParams { min: 62, ..d },
        ChunkerParams {
            min: (1 << 20) + 2,
            ..d
        },
        ChunkerParams {
            avg: 254,
            min: 64,
            ..d
        },
        ChunkerParams {
            max: (16 << 20) + 2,
            ..d
        },
        ChunkerParams { min: 65_537, ..d },
        ChunkerParams {
            min: d.avg + 2,
            ..d
        },
        ChunkerParams {
            max: d.avg - 2,
            ..d
        },
        ChunkerParams {
            normalization: 4,
            ..d
        },
    ] {
        assert!(
            matches!(bad.validate(), Err(KernelError::InvalidParams(_))),
            "{bad:?}"
        );
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        assert!(store_file(&store, HashAlgorithm::Sha384, b"x", &bad).is_err());
    }
}

#[test]
fn just_under_threshold_is_one_blob() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(MIB - 1);
    let id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let blob = Blob {
        content: data.clone(),
    };
    assert_eq!(id, ObjectId::of(HashAlgorithm::Sha384, &blob).unwrap());
    assert_eq!(check_object(&store.get(&id).unwrap()), Ok(ObjectKind::Blob));
    assert_eq!(read_file(&store, &id).unwrap(), data);
}

#[test]
fn exactly_threshold_is_chunked() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(MIB);
    let params = ChunkerParams::default();
    let id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let m = manifest_of(&store, &id);
    assert_eq!(id, ObjectId::of(HashAlgorithm::Sha384, &m).unwrap());
    assert_eq!(m.chunker_id, CHUNKER_ID);
    assert_eq!(m.params, params);
    assert_eq!(m.total_length, MIB as u64);
    assert!(!m.chunks.is_empty());
    assert_eq!(read_file(&store, &id).unwrap(), data);
}

#[test]
fn sha512_store_and_mismatched_algorithm() {
    let store = MemoryStore::new(HashAlgorithm::Sha512);
    let data = filler(2 * MIB);
    let id = store_file(
        &store,
        HashAlgorithm::Sha512,
        &data,
        &ChunkerParams::default(),
    )
    .unwrap();
    assert_eq!(id.alg(), HashAlgorithm::Sha512);
    assert!(manifest_of(&store, &id)
        .chunks
        .iter()
        .all(|(c, _)| c.alg() == HashAlgorithm::Sha512));
    assert_eq!(read_file(&store, &id).unwrap(), data);
    assert!(matches!(
        store_file(
            &store,
            HashAlgorithm::Sha384,
            b"x",
            &ChunkerParams::default()
        ),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn verify_chunk_accepts_each_chunk_alone_and_rejects_others() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(3 * MIB);
    let id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let m = manifest_of(&store, &id);
    assert!(m.chunks.len() > 1);
    for (i, (cid, _)) in m.chunks.iter().enumerate() {
        let enc = store.get(cid).unwrap();
        verify_chunk(&m, i, &enc).unwrap();
        let mut bad = enc.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(
            verify_chunk(&m, i, &bad),
            Err(KernelError::Integrity(_))
        ));
    }
    let first = store.get(&m.chunks[0].0).unwrap();
    assert!(matches!(
        verify_chunk(&m, 1, &first),
        Err(KernelError::Integrity(_))
    ));
    assert!(matches!(
        verify_chunk(&m, m.chunks.len(), &first),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn verify_chunk_rejects_a_length_the_chunk_does_not_have() {
    let content = filler(MIB);
    let enc = encode_chunk(&content).unwrap();
    let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &enc);
    let m = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams {
            max: 2 * MIB as u32,
            ..ChunkerParams::default()
        },
        total_length: MIB as u64 + 1,
        chunks: vec![(id, MIB as u64 + 1)],
    };
    assert!(matches!(
        verify_chunk(&m, 0, &enc),
        Err(KernelError::Integrity(_))
    ));
}

#[test]
fn read_file_rejects_inconsistent_manifests() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(MIB);
    let cid = store.put(&encode_chunk(&data).unwrap()).unwrap();
    let m = MIB as u64;
    let manifest = |chunk_len, total_length| FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length,
        chunks: vec![(cid.clone(), chunk_len)],
    };
    let good = store.put(&manifest(m, m).encode().unwrap()).unwrap();
    assert_eq!(read_file(&store, &good).unwrap(), data);
    for (len, total) in [(m - 1, m), (m, m + 1), (m + 1, m)] {
        let id = store.put(&manifest(len, total).encode().unwrap()).unwrap();
        assert!(matches!(read_file(&store, &id), Err(KernelError::Integrity(ref i)) if *i == id));
    }
    assert!(matches!(
        read_file(&store, &cid),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn read_file_checks_repeated_chunk_lengths_before_fetching_chunks() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();
    let len = u64::from(params.max);
    let total_length = (1 << 30) + len;
    let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"not present");
    let mut manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params,
        total_length,
        chunks: vec![(missing, len); (total_length / len) as usize],
    };
    let id = store.put(&manifest.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &id),
        Err(KernelError::NotFound(ref missing)) if missing == &manifest.chunks[0].0
    ));
    manifest.total_length -= 1;
    let id = store.put(&manifest.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &id),
        Err(KernelError::Integrity(ref found)) if found == &id
    ));
}

#[test]
fn manifests_must_have_known_parameters_and_lengths() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(MIB);
    let chunk = encode_chunk(&data).unwrap();
    let cid = store.put(&chunk).unwrap();
    let empty = store.put(&encode_chunk(b"").unwrap()).unwrap();
    let m = MIB as u64;
    let good = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: m,
        chunks: vec![(cid.clone(), m)],
    };
    let id = store.put(&good.encode().unwrap()).unwrap();
    assert_eq!(read_file(&store, &id).unwrap(), data);
    verify_chunk(&good, 0, &chunk).unwrap();

    let d = ChunkerParams::default();
    let bad = [
        FileManifest {
            chunker_id: "fastcdc-2016".into(),
            ..good.clone()
        },
        FileManifest {
            params: ChunkerParams {
                normalization: 4,
                ..d
            },
            ..good.clone()
        },
        FileManifest {
            params: ChunkerParams {
                min: d.max + 2,
                ..d
            },
            ..good.clone()
        },
        // A zero-length chunk, even one that keeps the lengths consistent.
        FileManifest {
            chunks: vec![(empty.clone(), 0), (cid.clone(), m)],
            ..good.clone()
        },
        // Under 1 MiB: such a file is a blob.
        FileManifest {
            total_length: m - 1,
            ..good.clone()
        },
    ];
    for manifest in bad {
        let id = store.put(&manifest.encode().unwrap()).unwrap();
        assert!(
            matches!(read_file(&store, &id), Err(KernelError::InvalidParams(_))),
            "{manifest:?}"
        );
        let last = manifest.chunks.len() - 1;
        assert!(
            matches!(
                verify_chunk(&manifest, last, &chunk),
                Err(KernelError::InvalidParams(_))
            ),
            "{manifest:?}"
        );
    }
}

#[test]
fn encode_chunk_pre_sizes_exact_wire_output() {
    let content = filler(8192);
    let encoded = encode_chunk(&content).unwrap();
    let via_struct = Chunk {
        content: content.clone(),
    }
    .encode()
    .unwrap();
    assert_eq!(encoded, via_struct);
    assert_eq!(encoded.capacity(), encoded.len());
}

#[test]
fn read_file_missing_chunk_after_first_valid_chunk_fails_cleanly() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();
    let len = u64::from(params.max);
    let first_data = filler(params.max as usize);
    let first_id = store.put(&encode_chunk(&first_data).unwrap()).unwrap();
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing second chunk");

    let mut chunks = vec![(first_id, len)];
    // Declare > 64 MiB total with repeated missing chunks after the valid first chunk.
    chunks.resize(128, (missing_id.clone(), len));
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params,
        total_length: len * (chunks.len() as u64),
        chunks,
    };
    let manifest_id = store.put(&manifest.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &manifest_id),
        Err(KernelError::NotFound(ref found)) if *found == missing_id
    ));
}

#[test]
fn read_file_and_verify_chunk_report_malformed_encodings() {
    use crate::error::DecodeError;

    struct RawStore(Vec<u8>);
    impl ObjectStore for RawStore {
        fn put(&self, _encoded: &[u8]) -> Result<ObjectId, KernelError> {
            unimplemented!()
        }
        fn get(&self, _id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            Ok(self.0.clone())
        }
        fn contains(&self, _id: &ObjectId) -> Result<bool, KernelError> {
            Ok(true)
        }
    }

    let dummy_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy");
    assert!(matches!(
        read_file(&RawStore(b"pqvcs/blob".to_vec()), &dummy_id),
        Err(KernelError::Decode(DecodeError::Truncated))
    ));
    assert!(matches!(
        read_file(&RawStore(b"pqvcs/unknown/v1\0".to_vec()), &dummy_id),
        Err(KernelError::Decode(DecodeError::UnknownRecord { .. }))
    ));
    assert!(matches!(
        read_file(
            &RawStore(b"pqvcs/blob/v1\0\xff\xff\xff\xff".to_vec()),
            &dummy_id
        ),
        Err(KernelError::Decode(DecodeError::LengthExceedsInput))
    ));
    let mut trailing_blob = encode_content(Blob::TAG, b"hi").unwrap();
    trailing_blob.push(0);
    assert!(matches!(
        read_file(&RawStore(trailing_blob), &dummy_id),
        Err(KernelError::Decode(DecodeError::TrailingBytes))
    ));

    // verify_chunk rejects malformed chunk bytes even when their hash matches the manifest.
    let mut trailing_chunk = encode_chunk(&filler(MIB)).unwrap();
    trailing_chunk.push(0);
    let trailing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, &trailing_chunk);
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: MIB as u64,
        chunks: vec![(trailing_id, MIB as u64)],
    };
    assert!(matches!(
        verify_chunk(&manifest, 0, &trailing_chunk),
        Err(KernelError::Decode(DecodeError::TrailingBytes))
    ));

    let oversized_chunk = b"pqvcs/chunk/v1\0\xff\xff\xff\xff";
    let oversized_id = ObjectId::of_encoded(HashAlgorithm::Sha384, oversized_chunk);
    let manifest_oversized = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: MIB as u64,
        chunks: vec![(oversized_id, MIB as u64)],
    };
    assert!(matches!(
        verify_chunk(&manifest_oversized, 0, oversized_chunk),
        Err(KernelError::Decode(DecodeError::LengthExceedsInput))
    ));
}

#[test]
fn store_and_read_file_work_with_non_sync_store_and_fs_batch() {
    use std::cell::RefCell;

    struct NonSyncStore {
        inner: MemoryStore,
        puts: RefCell<usize>,
        gets: RefCell<usize>,
    }

    impl ObjectStore for NonSyncStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            *self.puts.borrow_mut() += 1;
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.gets.borrow_mut() += 1;
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let data = filler(3 * MIB);
    let params = ChunkerParams::default();
    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        puts: RefCell::new(0),
        gets: RefCell::new(0),
    };
    let id = store_file(&non_sync, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert!(*non_sync.puts.borrow() > 2);
    assert_eq!(read_file(&non_sync, &id).unwrap(), data);
    assert!(*non_sync.gets.borrow() > 2);

    // Bit-for-bit identical ObjectId with MemoryStore and FsStoreBatch.
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    assert_eq!(
        store_file(&mem, HashAlgorithm::Sha384, &data, &params).unwrap(),
        id
    );
    assert_eq!(read_file(&mem, &id).unwrap(), data);

    let dir = crate::store::test_dir::TestDir::new("chunk-fs-batch");
    let fs_store = crate::store::FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let batch = fs_store.batch();
    assert_eq!(
        store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap(),
        id
    );
    batch.finish().unwrap();
    assert_eq!(read_file(&fs_store, &id).unwrap(), data);
}

#[test]
fn read_file_reports_deterministic_integrity_and_not_found_in_parallel_batches() {
    let dir = crate::store::test_dir::TestDir::new("chunk-parallel-errors");
    let store = crate::store::FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let data = filler(3 * MIB);
    let params = ChunkerParams::default();
    let batch = store.batch();
    let id = store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();

    let manifest = FileManifest::decode(&store.get(&id).unwrap()).unwrap();
    assert!(manifest.chunks.len() >= 4);

    // Corrupt chunk 2 and chunk 3: chunk 2 must be reported deterministically.
    let c2 = &manifest.chunks[2].0;
    let c3 = &manifest.chunks[3].0;
    for cid in [c2, c3] {
        let path = store.object_path(cid);
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &bytes).unwrap();
    }
    let err = read_file(&store, &id).unwrap_err();
    assert!(
        matches!(err, KernelError::Integrity(ref bad_id) if bad_id == c2),
        "expected Integrity({c2}), got {err:?}"
    );

    // Remove chunk 1: chunk 1 NotFound must precede chunk 2 Integrity.
    let c1 = &manifest.chunks[1].0;
    std::fs::remove_file(store.object_path(c1)).unwrap();
    let err = read_file(&store, &id).unwrap_err();
    assert!(
        matches!(err, KernelError::NotFound(ref missing_id) if missing_id == c1),
        "expected NotFound({c1}), got {err:?}"
    );
}

#[test]
fn read_file_and_verify_chunk_enforce_manifest_bounds() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();
    let min = params.min as usize;
    let max = params.max as usize;

    // 16 chunks of `params.min` (1 MiB) plus one final shorter chunk (100 B)
    // sits right on the `floor(total_length / params.min) + 1` boundary.
    let min_chunk_bytes = encode_chunk(&filler(min)).unwrap();
    let min_cid = store.put(&min_chunk_bytes).unwrap();
    let tail_chunk_bytes = encode_chunk(&filler(100)).unwrap();
    let tail_cid = store.put(&tail_chunk_bytes).unwrap();

    let mut boundary_chunks = vec![(min_cid.clone(), min as u64); 16];
    boundary_chunks.push((tail_cid.clone(), 100));
    let boundary_manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params,
        total_length: MIB as u64 + 100,
        chunks: boundary_chunks,
    };
    let boundary_id = store.put(&boundary_manifest.encode().unwrap()).unwrap();
    assert_eq!(read_file(&store, &boundary_id).unwrap().len(), MIB + 100);
    verify_chunk(&boundary_manifest, 0, &min_chunk_bytes).unwrap();
    verify_chunk(&boundary_manifest, 16, &tail_chunk_bytes).unwrap();

    // One more chunk exceeds `floor(total_length / params.min) + 1`:
    // both read_file and verify_chunk reject with InvalidParams.
    let half_min = (min / 2) as u64;
    let too_many = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params,
        total_length: MIB as u64,
        chunks: vec![(min_cid.clone(), half_min); 32],
    };
    let too_many_id = store.put(&too_many.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &too_many_id),
        Err(KernelError::InvalidParams(_))
    ));
    assert!(matches!(
        verify_chunk(&too_many, 0, &min_chunk_bytes),
        Err(KernelError::InvalidParams(_))
    ));

    // A declared chunk length above `params.max`:
    // read_file rejects with Integrity(manifest_id) before fetching chunks;
    // verify_chunk rejects with InvalidParams (not Integrity for the chunk).
    let over_max_chunk = encode_chunk(&filler(max + 1)).unwrap();
    let over_max_cid = store.put(&over_max_chunk).unwrap();
    let over_max = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params,
        total_length: (max + 1) as u64,
        chunks: vec![(over_max_cid, (max + 1) as u64)],
    };
    let over_max_id = store.put(&over_max.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &over_max_id),
        Err(KernelError::Integrity(ref found)) if *found == over_max_id
    ));
    assert!(matches!(
        verify_chunk(&over_max, 0, &over_max_chunk),
        Err(KernelError::InvalidParams(_))
    ));

    // Inconsistent declared length sum (both under-sum and over-sum):
    // read_file rejects with Integrity(manifest_id); verify_chunk rejects with InvalidParams.
    let full_chunk = encode_chunk(&filler(max)).unwrap();
    let full_cid = store.put(&full_chunk).unwrap();
    for (chunk_len, total_length) in [(max as u64 - 1, max as u64), (max as u64, max as u64 + 1)] {
        let bad_sum = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params,
            total_length,
            chunks: vec![(full_cid.clone(), chunk_len)],
        };
        let bad_sum_id = store.put(&bad_sum.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &bad_sum_id),
            Err(KernelError::Integrity(ref found)) if *found == bad_sum_id
        ));
        assert!(matches!(
            verify_chunk(&bad_sum, 0, &full_chunk),
            Err(KernelError::InvalidParams(_))
        ));
    }

    // Known non-file object kinds (e.g., M2 Tree) fail read_file with InvalidParams.
    let tree = crate::history::Tree::new(vec![]).unwrap();
    let tree_id = store.put(&tree.encode().unwrap()).unwrap();
    assert!(matches!(
        read_file(&store, &tree_id),
        Err(KernelError::InvalidParams(_))
    ));
}

/// A reader that yields at most `step` bytes per `read` call and injects
/// occasional `Interrupted` errors to exercise short-read handling.
struct ShortReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
    calls: usize,
}

impl<'a> ShortReader<'a> {
    fn new(data: &'a [u8], step: usize) -> Self {
        Self {
            data,
            pos: 0,
            step,
            calls: 0,
        }
    }
}

impl io::Read for ShortReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls.is_multiple_of(5) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.step).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn store_file_reader_matches_store_file_across_boundaries() {
    let params = ChunkerParams::default();
    for size in [0, 1, 17, 8_192, MIB - 1, MIB, MIB + 1, 3 * MIB + 137] {
        let data = filler(size);
        let s1 = MemoryStore::new(HashAlgorithm::Sha384);
        let s2 = MemoryStore::new(HashAlgorithm::Sha384);

        let id_slice = store_file(&s1, HashAlgorithm::Sha384, &data, &params).unwrap();
        let (id_stream, len_stream) = store_file_reader(
            &s2,
            HashAlgorithm::Sha384,
            ShortReader::new(&data, 4099),
            &params,
        )
        .unwrap();

        assert_eq!(id_stream, id_slice, "ObjectId mismatch at size {size}");
        assert_eq!(len_stream, size as u64, "length mismatch at size {size}");
        assert_eq!(
            s2.get(&id_stream).unwrap(),
            s1.get(&id_slice).unwrap(),
            "encoded root object mismatch at size {size}"
        );

        // Verify streaming read helpers on the stored object.
        let mut written = Vec::new();
        let n = read_file_to_writer(&s2, &id_stream, &mut written).unwrap();
        assert_eq!(n, size as u64);
        assert_eq!(written, data);

        let mut reader = open_file(&s2, &id_stream).unwrap();
        assert_eq!(reader.total_length(), size as u64);
        let mut from_read = Vec::new();
        reader.read_to_end(&mut from_read).unwrap();
        assert_eq!(from_read, data);

        for prefix_len in [0, 1, 100, 8_192, MIB + 10] {
            let got = read_file_prefix(&s2, &id_stream, prefix_len).unwrap();
            assert_eq!(got, data[..size.min(prefix_len)]);
        }
    }
}

#[test]
fn streaming_readers_detect_corrupted_chunks_and_bad_manifests() {
    use std::cell::Cell;

    struct CorruptingStore {
        inner: MemoryStore,
        corrupt_target: Option<ObjectId>,
        get_count: Cell<usize>,
    }

    impl ObjectStore for CorruptingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.get_count.set(self.get_count.get() + 1);
            if self.corrupt_target.as_ref() == Some(id) {
                return Err(KernelError::Integrity(id.clone()));
            }
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let inner = MemoryStore::new(HashAlgorithm::Sha384);
    let data = filler(3 * MIB);
    let id = store_file(
        &inner,
        HashAlgorithm::Sha384,
        &data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let manifest = manifest_of(&inner, &id);
    assert!(manifest.chunks.len() >= 3);

    // read_file_prefix only fetches the manifest + first chunk (2 gets total).
    let counting = CorruptingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        corrupt_target: None,
        get_count: Cell::new(0),
    };
    let (counted_id, _) = store_file_reader(
        &counting,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &ChunkerParams::default(),
    )
    .unwrap();
    let prefix = read_file_prefix(&counting, &counted_id, 8_192).unwrap();
    assert_eq!(prefix, &data[..8_192]);
    assert_eq!(
        counting.get_count.get(),
        2,
        "prefix read should fetch only manifest + first chunk"
    );

    // Corrupted second chunk is detected by open_file and read_file_to_writer.
    let second_chunk_id = manifest.chunks[1].0.clone();
    let corrupt = CorruptingStore {
        inner,
        corrupt_target: Some(second_chunk_id.clone()),
        get_count: Cell::new(0),
    };
    let mut sink = Vec::new();
    assert!(matches!(
        read_file_to_writer(&corrupt, &id, &mut sink),
        Err(KernelError::Integrity(ref bad)) if *bad == second_chunk_id
    ));

    let mut reader = open_file(&corrupt, &id).unwrap();
    assert!(reader.next_chunk().unwrap().is_some());
    assert!(matches!(
        reader.next_chunk(),
        Err(KernelError::Integrity(ref bad)) if *bad == second_chunk_id
    ));

    // Wrong declared chunk length and truncated manifest both return KernelError::Integrity.
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let chunk_data = filler(MIB);
    let cid = store.put(&encode_chunk(&chunk_data).unwrap()).unwrap();
    let wrong_chunk_len = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: MIB as u64 - 1,
        chunks: vec![(cid.clone(), MIB as u64 - 1)],
    };
    let bad_id = store.put(&wrong_chunk_len.encode().unwrap()).unwrap();
    // total_length = MIB - 1 is under CHUNK_THRESHOLD so InvalidParams;
    // test wrong chunk length above CHUNK_THRESHOLD below.
    assert!(matches!(
        open_file(&store, &bad_id),
        Err(KernelError::InvalidParams(_))
    ));

    let cid2 = store.put(&encode_chunk(&filler(MIB / 2)).unwrap()).unwrap();
    let wrong_len_manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: MIB as u64 + (MIB / 2) as u64 + 1,
        chunks: vec![(cid.clone(), MIB as u64), (cid2, (MIB / 2) as u64 + 1)],
    };
    let wrong_len_id = store.put(&wrong_len_manifest.encode().unwrap()).unwrap();
    let mut out = Vec::new();
    assert!(matches!(
        read_file_to_writer(&store, &wrong_len_id, &mut out),
        Err(KernelError::Integrity(ref i)) if *i == wrong_len_id
    ));

    // Truncated manifest (chunks sum < total_length) fails upfront on open_file.
    let truncated_manifest = FileManifest {
        chunker_id: CHUNKER_ID.into(),
        params: ChunkerParams::default(),
        total_length: 2 * MIB as u64,
        chunks: vec![(cid, MIB as u64)],
    };
    let trunc_id = store.put(&truncated_manifest.encode().unwrap()).unwrap();
    assert!(matches!(
        open_file(&store, &trunc_id),
        Err(KernelError::Integrity(ref i)) if *i == trunc_id
    ));
}

#[test]
fn store_file_pipelined_matches_serial_and_single_chunk_manifests() {
    use std::cell::RefCell;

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

    // Small chunks over 2 MiB produce > MAX_BATCH_CHUNKS (64), exercising multiple windows.
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    // Build reference manifest via the direct serial path.
    let serial_store = MemoryStore::new(HashAlgorithm::Sha384);
    let cdc = FastCDC::with_level(
        &data,
        params.min as usize,
        params.avg as usize,
        params.max as usize,
        params.level().unwrap(),
    );
    let serial_chunks = store_chunks_serial(
        &serial_store,
        HashAlgorithm::Sha384,
        cdc.map(|c| slice_chunk(&data, c.offset, c.length)),
    )
    .unwrap();
    assert!(serial_chunks.len() > MAX_BATCH_CHUNKS);
    let expected_manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params,
        total_length: data.len() as u64,
        chunks: serial_chunks,
    };
    let expected_manifest_bytes = expected_manifest.encode().unwrap();
    let expected_id = serial_store.put(&expected_manifest_bytes).unwrap();

    // Pipelined MemoryStore.
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let mem_id = store_file(&mem, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(mem_id, expected_id);
    assert_eq!(mem.get(&mem_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&mem, &mem_id).unwrap(), data);

    // Pipelined FsStore.
    let dir_fs = crate::store::test_dir::TestDir::new("chunk-pipelined-fs");
    let fs_store = crate::store::FsStore::new(dir_fs.path(), HashAlgorithm::Sha384);
    let fs_id = store_file(&fs_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(fs_id, expected_id);
    assert_eq!(fs_store.get(&fs_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store, &fs_id).unwrap(), data);

    // Pipelined FsStoreBatch.
    let dir_batch = crate::store::test_dir::TestDir::new("chunk-pipelined-batch");
    let fs_store_b = crate::store::FsStore::new(dir_batch.path(), HashAlgorithm::Sha384);
    let batch = fs_store_b.batch();
    let batch_id = store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_id, expected_id);
    assert_eq!(fs_store_b.get(&batch_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store_b, &batch_id).unwrap(), data);

    // Pipelined !Sync store.
    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        puts: RefCell::new(0),
    };
    let ns_id = store_file(&non_sync, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(ns_id, expected_id);
    assert_eq!(non_sync.get(&ns_id).unwrap(), expected_manifest_bytes);
    assert!(*non_sync.puts.borrow() > MAX_BATCH_CHUNKS);
    assert_eq!(read_file(&non_sync, &ns_id).unwrap(), data);

    // Single-chunk file >= CHUNK_THRESHOLD takes the direct no-thread path.
    let single_data = filler(MIB);
    let single_params = ChunkerParams {
        min: MIB as u32,
        avg: MIB as u32,
        max: MIB as u32,
        normalization: 1,
    };
    let single_mem = MemoryStore::new(HashAlgorithm::Sha384);
    let single_id = store_file(
        &single_mem,
        HashAlgorithm::Sha384,
        &single_data,
        &single_params,
    )
    .unwrap();
    let single_manifest = manifest_of(&single_mem, &single_id);
    assert_eq!(single_manifest.chunks.len(), 1);
    assert_eq!(read_file(&single_mem, &single_id).unwrap(), single_data);
}

#[test]
fn store_file_chunked_rejects_mismatched_algorithm_across_stores() {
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
        store_file(&mem, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));

    let dir = crate::store::test_dir::TestDir::new("chunk-alg-mismatch-fs");
    let fs_store = crate::store::FsStore::new(dir.path(), HashAlgorithm::Sha512);
    assert!(matches!(
        store_file(&fs_store, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));

    let batch = fs_store.batch();
    assert!(matches!(
        store_file(&batch, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
    batch.finish().unwrap();

    let non_sync = NonSyncStore {
        inner: MemoryStore::new(HashAlgorithm::Sha512),
        _marker: RefCell::new(()),
    };
    assert!(matches!(
        store_file(&non_sync, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
}

#[test]
fn run_pipelined_chunks_reports_lowest_index_error_deterministically() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payloads: Vec<Vec<u8>> = (0..32)
        .map(|i| format!("chunk-payload-{i}").into_bytes())
        .collect();
    let iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));

    let err = run_pipelined_chunks(&store, HashAlgorithm::Sha384, iter, 4, |idx, content| {
        if idx == 7 {
            // Delay index 7 so higher-index errors arrive at the consumer first.
            std::thread::sleep(std::time::Duration::from_millis(20));
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        if idx == 19 || idx == 25 {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &idx.to_be_bytes());
            return Err(KernelError::NotFound(id));
        }
        prepare_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap_err();

    let expected = ObjectId::of_encoded(HashAlgorithm::Sha384, &7usize.to_be_bytes());
    assert!(
        matches!(err, KernelError::NotFound(ref id) if *id == expected),
        "expected lowest-index error for index 7, got {err:?}"
    );
}

#[test]
fn run_pipelined_chunks_propagates_worker_panic_without_deadlock() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let payloads: Vec<Vec<u8>> = (0..96)
        .map(|i| format!("panic-payload-{i}").into_bytes())
        .collect();
    let iter = payloads.iter().map(|p| Ok((p.as_slice(), p.len() as u64)));

    let err = run_pipelined_chunks(&store, HashAlgorithm::Sha384, iter, 3, |idx, content| {
        if idx == 5 {
            panic!("synthetic worker panic for deadlock regression test");
        }
        prepare_chunk(HashAlgorithm::Sha384, content)
    })
    .unwrap_err();

    assert!(
        matches!(err, KernelError::Io(_)),
        "expected Io error for worker panic, got {err:?}"
    );
}

#[test]
fn store_file_reader_uses_put_batch_and_read_file_to_writer_uses_get_batch() {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    struct CountingBatchStore {
        inner: MemoryStore,
        put_calls: Cell<usize>,
        put_batch_calls: Cell<usize>,
        put_prepared_batch_calls: Cell<usize>,
        max_put_prepared_batch: Cell<usize>,
        get_calls: Cell<usize>,
        get_batch_calls: Cell<usize>,
        max_get_batch: Cell<usize>,
    }

    impl CountingBatchStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                put_calls: Cell::new(0),
                put_batch_calls: Cell::new(0),
                put_prepared_batch_calls: Cell::new(0),
                max_put_prepared_batch: Cell::new(0),
                get_calls: Cell::new(0),
                get_batch_calls: Cell::new(0),
                max_get_batch: Cell::new(0),
            }
        }

        fn reset_counts(&self) {
            self.put_calls.set(0);
            self.put_batch_calls.set(0);
            self.put_prepared_batch_calls.set(0);
            self.max_put_prepared_batch.set(0);
            self.get_calls.set(0);
            self.get_batch_calls.set(0);
            self.max_get_batch.set(0);
        }
    }

    impl ObjectStore for CountingBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.put_calls.set(self.put_calls.get() + 1);
            self.inner.put(encoded)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.get_calls.set(self.get_calls.get() + 1);
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }

        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.put_batch_calls.set(self.put_batch_calls.get() + 1);
            self.inner.put_batch(encoded)
        }

        fn put_prepared_batch(
            &self,
            objects: Vec<crate::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            self.put_prepared_batch_calls
                .set(self.put_prepared_batch_calls.get() + 1);
            self.max_put_prepared_batch
                .set(self.max_put_prepared_batch.get().max(objects.len()));
            self.inner.put_prepared_batch(objects)
        }

        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.get_batch_calls.set(self.get_batch_calls.get() + 1);
            self.max_get_batch
                .set(self.max_get_batch.get().max(ids.len()));
            self.inner.get_batch(ids)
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

    // Small chunks over 2 MiB exceed MAX_BATCH_CHUNKS (64), exercising multiple windows.
    let data = filler(2 * MIB);
    let params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };

    let ref_store = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&ref_store, HashAlgorithm::Sha384, &data, &params).unwrap();

    let store = CountingBatchStore::new();
    let reader = NonSendReader {
        inner: io::Cursor::new(data.clone()),
        _not_send: Rc::new(RefCell::new(())),
    };
    let (stream_id, stream_len) =
        store_file_reader(&store, HashAlgorithm::Sha384, reader, &params).unwrap();
    assert_eq!(stream_id, expected_id);
    assert_eq!(stream_len, data.len() as u64);
    assert_eq!(
        store.put_batch_calls.get(),
        0,
        "store_file_reader should use put_prepared_batch, not put_batch"
    );
    assert!(
        store.put_prepared_batch_calls.get() >= 2,
        "expected multiple put_prepared_batch windows, got {}",
        store.put_prepared_batch_calls.get()
    );
    assert!(store.max_put_prepared_batch.get() <= MAX_BATCH_CHUNKS);
    assert_eq!(store.put_calls.get(), 1, "only root manifest uses put");
    assert_eq!(
        store.inner.get(&stream_id).unwrap(),
        ref_store.get(&expected_id).unwrap()
    );

    // read_file_to_writer fetches manifest chunks via get_batch in bounded windows.
    store.reset_counts();
    let mut out = Vec::new();
    let written = read_file_to_writer(&store, &stream_id, &mut out).unwrap();
    assert_eq!(written, data.len() as u64);
    assert_eq!(out, data);
    assert_eq!(store.get_calls.get(), 1, "only root manifest uses get");
    assert!(
        store.get_batch_calls.get() >= 2,
        "expected multiple get_batch windows, got {}",
        store.get_batch_calls.get()
    );
    assert!(store.max_get_batch.get() <= MAX_BATCH_CHUNKS);

    // read_file_prefix remains strictly lazy: 2 get calls (manifest + first chunk) and 0 get_batch calls.
    store.reset_counts();
    let prefix = read_file_prefix(&store, &stream_id, 4_096).unwrap();
    assert_eq!(prefix, &data[..4_096]);
    assert_eq!(store.get_calls.get(), 2);
    assert_eq!(store.get_batch_calls.get(), 0);

    // Single-chunk manifest uses put and get directly without batch calls.
    let single_data = filler(MIB);
    let single_params = ChunkerParams {
        min: MIB as u32,
        avg: MIB as u32,
        max: MIB as u32,
        normalization: 1,
    };
    store.reset_counts();
    let (single_id, single_len) = store_file_reader(
        &store,
        HashAlgorithm::Sha384,
        io::Cursor::new(&single_data),
        &single_params,
    )
    .unwrap();
    assert_eq!(single_len, single_data.len() as u64);
    assert_eq!(store.put_batch_calls.get(), 0);
    assert_eq!(store.put_prepared_batch_calls.get(), 0);
    assert_eq!(
        store.put_calls.get(),
        2,
        "single-chunk manifest uses put for chunk and manifest"
    );

    store.reset_counts();
    let mut single_out = Vec::new();
    let single_written = read_file_to_writer(&store, &single_id, &mut single_out).unwrap();
    assert_eq!(single_written, single_data.len() as u64);
    assert_eq!(single_out, single_data);
    assert_eq!(store.get_batch_calls.get(), 0);
    assert_eq!(store.get_calls.get(), 2);
}

#[test]
fn store_file_reader_and_read_file_to_writer_batch_error_paths() {
    use std::cell::Cell;

    struct ShortPutBatchStore {
        inner: MemoryStore,
        put_batch_calls: Cell<usize>,
    }
    impl ObjectStore for ShortPutBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn put_batch(&self, encoded: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
            self.put_batch_calls.set(self.put_batch_calls.get() + 1);
            let mut ids = self.inner.put_batch(encoded)?;
            ids.pop();
            Ok(ids)
        }
        fn put_prepared_batch(
            &self,
            objects: Vec<crate::store::PreparedObject>,
        ) -> Result<Vec<ObjectId>, KernelError> {
            let mut ids = self.inner.put_prepared_batch(objects)?;
            ids.pop();
            Ok(ids)
        }
    }

    struct ShortGetBatchStore(MemoryStore);
    impl ObjectStore for ShortGetBatchStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.0.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.0.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.0.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            let mut vals = self.0.get_batch(ids)?;
            vals.pop();
            Ok(vals)
        }
    }

    struct FailingWriter {
        remaining: usize,
    }
    impl io::Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "synthetic write error",
                ));
            }
            let n = buf.len().min(self.remaining);
            self.remaining -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let data = filler(2 * MIB);
    let params = ChunkerParams::default();

    // Short put_prepared_batch response -> InvalidParams, with zero put_batch calls.
    let short_put = ShortPutBatchStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        put_batch_calls: Cell::new(0),
    };
    assert!(matches!(
        store_file_reader(
            &short_put,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));
    assert_eq!(short_put.put_batch_calls.get(), 0);

    // Wrong hash algorithm from store -> InvalidParams.
    let wrong_alg = MemoryStore::new(HashAlgorithm::Sha512);
    assert!(matches!(
        store_file_reader(
            &wrong_alg,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &params
        ),
        Err(KernelError::InvalidParams(_))
    ));

    // Short get_batch response -> Integrity(manifest_id).
    let inner = MemoryStore::new(HashAlgorithm::Sha384);
    let id = store_file(&inner, HashAlgorithm::Sha384, &data, &params).unwrap();
    let short_get = ShortGetBatchStore(inner);
    let mut sink = Vec::new();
    assert!(matches!(
        read_file_to_writer(&short_get, &id, &mut sink),
        Err(KernelError::Integrity(ref bad)) if *bad == id
    ));

    // Non-file object (Chunk) -> InvalidParams.
    let chunk_id = short_get.0.put(&encode_chunk(b"hello").unwrap()).unwrap();
    assert!(matches!(
        read_file_to_writer(&short_get.0, &chunk_id, &mut sink),
        Err(KernelError::InvalidParams(_))
    ));

    // Mid-window writer error stops streaming and surfaces KernelError::Io.
    struct WindowCountStore {
        inner: MemoryStore,
        get_batch_calls: Cell<usize>,
    }
    impl ObjectStore for WindowCountStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.get_batch_calls.set(self.get_batch_calls.get() + 1);
            self.inner.get_batch(ids)
        }
    }
    let small_params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    let wc_store = WindowCountStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        get_batch_calls: Cell::new(0),
    };
    let multi_win_id =
        store_file(&wc_store.inner, HashAlgorithm::Sha384, &data, &small_params).unwrap();
    let mut failing = FailingWriter { remaining: 1024 };
    assert!(matches!(
        read_file_to_writer(&wc_store, &multi_win_id, &mut failing),
        Err(KernelError::Io(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));
    assert_eq!(
        wc_store.get_batch_calls.get(),
        1,
        "should stop after first window when writer fails mid-window"
    );

    // Deterministic lowest-index corruption error across multiple corrupt chunks in FsStore.
    let dir = crate::store::test_dir::TestDir::new("chunk-rftw-corrupt-lowest");
    let fs_store = crate::store::FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let fs_id = store_file(&fs_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    let manifest = FileManifest::decode(&fs_store.get(&fs_id).unwrap()).unwrap();
    assert!(manifest.chunks.len() >= 4);
    let corrupt_low = manifest.chunks[1].0.clone();
    let corrupt_high = manifest.chunks[3].0.clone();
    for bad_cid in [&corrupt_low, &corrupt_high] {
        let path = fs_store.object_path(bad_cid);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&path, bytes).unwrap();
    }
    let mut out = Vec::new();
    assert!(matches!(
        read_file_to_writer(&fs_store, &fs_id, &mut out),
        Err(KernelError::Integrity(ref bad)) if *bad == corrupt_low
    ));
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
    let serial_cdc = StreamCDC::with_level(
        io::Cursor::new(data.as_slice()),
        params.min as usize,
        params.avg as usize,
        params.max as usize,
        params.level().unwrap(),
    );
    let serial_chunks = store_owned_chunks_serial(
        &serial_store,
        HashAlgorithm::Sha384,
        serial_cdc.map(map_stream_chunk),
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
    let dir_fs = crate::store::test_dir::TestDir::new("chunk-reader-pipelined-fs");
    let fs_store = crate::store::FsStore::new(dir_fs.path(), HashAlgorithm::Sha384);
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
    let dir_batch = crate::store::test_dir::TestDir::new("chunk-reader-pipelined-batch");
    let fs_store_b = crate::store::FsStore::new(dir_batch.path(), HashAlgorithm::Sha384);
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

    let dir = crate::store::test_dir::TestDir::new("chunk-reader-alg-mismatch-fs");
    let fs_store = crate::store::FsStore::new(dir.path(), HashAlgorithm::Sha512);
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
            objects: Vec<crate::store::PreparedObject>,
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
