use super::{filler, ShortReader, MIB};
use super::{
    io, read_blob_from_reader, read_file, read_small_file_blob, store_file, store_file_reader,
    Blob, ChunkerParams, HashAlgorithm, SmallFileBlob,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::store::ObjectStore;
use std::io::Read;

#[test]
fn read_small_file_blob_encodes_without_reallocation_and_handles_threshold_boundaries() {
    let header_len = pqvcs_kernel::object::content_header_len(Blob::TAG);
    for size in [0, 1, 17, 4_096, MIB - 1] {
        let data = filler(size);
        let mut cursor = io::Cursor::new(&data);
        let res = read_small_file_blob(&mut cursor, size as u64).unwrap();
        match res {
            SmallFileBlob::Blob { encoded, len } => {
                assert_eq!(len, size as u64);
                assert_eq!(
                    encoded,
                    Blob {
                        content: data.clone()
                    }
                    .encode()
                    .unwrap()
                );
                // Single upfront allocation: header + exact payload + 32-byte EOF probe slack.
                assert_eq!(
                    encoded.capacity(),
                    header_len + size + 32,
                    "unexpected reallocation at size {size}"
                );
            }
            SmallFileBlob::ReachedThreshold { .. } => {
                panic!("expected SmallFileBlob::Blob for size {size}");
            }
        }
    }

    // File growing between stat (small size_hint) and read: still under threshold.
    let grown_small = filler(8_192);
    let mut short = ShortReader::new(&grown_small, 1_000);
    match read_small_file_blob(&mut short, 64).unwrap() {
        SmallFileBlob::Blob { encoded, len } => {
            assert_eq!(len, grown_small.len() as u64);
            assert_eq!(
                encoded,
                Blob {
                    content: grown_small
                }
                .encode()
                .unwrap()
            );
        }
        SmallFileBlob::ReachedThreshold { .. } => panic!("expected Blob"),
    }

    // Files at or above CHUNK_THRESHOLD return ReachedThreshold with exact prefix,
    // and chaining with the remaining reader matches store_file bit-for-bit.
    let params = ChunkerParams::default();
    for size in [MIB, MIB + 1, MIB + 8_192] {
        let data = filler(size);
        let mut reader = ShortReader::new(&data, 65_537);
        let prefix = match read_small_file_blob(&mut reader, 4_096).unwrap() {
            SmallFileBlob::ReachedThreshold { prefix } => prefix,
            SmallFileBlob::Blob { .. } => panic!("expected ReachedThreshold at size {size}"),
        };
        assert_eq!(prefix.len(), MIB);
        assert_eq!(prefix, &data[..MIB]);

        let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
        let s_chain = MemoryStore::new(HashAlgorithm::Sha384);
        let expected_id = store_file(&s_ref, HashAlgorithm::Sha384, &data, &params).unwrap();
        let mut chained = io::Cursor::new(prefix).chain(&mut reader);
        let (chained_id, chained_len) =
            store_file_reader(&s_chain, HashAlgorithm::Sha384, &mut chained, &params).unwrap();
        assert_eq!(chained_id, expected_id);
        assert_eq!(chained_len, size as u64);
    }

    // read_blob_from_reader keeps even >= CHUNK_THRESHOLD payloads as a single Blob.
    for size in [0, 64, MIB + 128] {
        let data = filler(size);
        let mut cursor = io::Cursor::new(&data);
        let (encoded, len) = read_blob_from_reader(&mut cursor, size as u64).unwrap();
        assert_eq!(len, size as u64);
        assert_eq!(encoded, Blob { content: data }.encode().unwrap());
    }
}

#[test]
fn store_file_reader_with_prefix_handles_grown_and_shrunken_files() {
    use pqvcs_kernel::chunk::store_file_reader_with_prefix;

    let param_sets = [
        ChunkerParams::default(),
        ChunkerParams {
            min: 16 << 10,
            avg: 64 << 10,
            max: 256 << 10,
            normalization: 1,
        },
        ChunkerParams {
            min: 256 << 10,
            avg: 1 << 20,
            max: 4 << 20,
            normalization: 1,
        },
    ];

    // 1. Grown-file prefix handoff: read_small_file_blob reaches CHUNK_THRESHOLD,
    //    then store_file_reader_with_prefix consumes prefix directly with remaining reader.
    for params in &param_sets {
        for size in [MIB, MIB + 1, 3 * MIB + 137] {
            let data = filler(size);
            let mut reader = ShortReader::new(&data, 65_537);
            let prefix = match read_small_file_blob(&mut reader, 4_096).unwrap() {
                SmallFileBlob::ReachedThreshold { prefix } => prefix,
                SmallFileBlob::Blob { .. } => panic!("expected ReachedThreshold at size {size}"),
            };
            assert_eq!(prefix.len(), MIB);

            let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
            let s_pref = MemoryStore::new(HashAlgorithm::Sha384);
            let expected_id = store_file(&s_ref, HashAlgorithm::Sha384, &data, params).unwrap();
            let (got_id, got_len) = store_file_reader_with_prefix(
                &s_pref,
                HashAlgorithm::Sha384,
                prefix,
                &mut reader,
                params,
            )
            .unwrap();
            assert_eq!(got_id, expected_id);
            assert_eq!(got_len, size as u64);
            assert_eq!(
                s_pref.get(&got_id).unwrap(),
                s_ref.get(&expected_id).unwrap()
            );
            assert_eq!(read_file(&s_pref, &got_id).unwrap(), data);
        }
    }

    // 2. Partial prefix (< CHUNK_THRESHOLD) that either reaches threshold or ends as a Blob.
    let default_params = ChunkerParams::default();
    let large = filler(2 * MIB + 512);
    let (prefix_part, tail_part) = large.split_at(128 << 10);
    let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
    let s_part = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_large =
        store_file(&s_ref, HashAlgorithm::Sha384, &large, &default_params).unwrap();
    let (got_large, got_len) = store_file_reader_with_prefix(
        &s_part,
        HashAlgorithm::Sha384,
        prefix_part.to_vec(),
        ShortReader::new(tail_part, 32 << 10),
        &default_params,
    )
    .unwrap();
    assert_eq!(got_large, expected_large);
    assert_eq!(got_len, large.len() as u64);

    // 3. Shrunken file (empty or small prefix, EOF below CHUNK_THRESHOLD) falls back to Blob.
    for size in [0, 17, 4_096, MIB - 1] {
        let data = filler(size);
        let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
        let s_shrunk = MemoryStore::new(HashAlgorithm::Sha384);
        let expected_id =
            store_file(&s_ref, HashAlgorithm::Sha384, &data, &default_params).unwrap();
        let (got_id, got_len) = store_file_reader_with_prefix(
            &s_shrunk,
            HashAlgorithm::Sha384,
            Vec::new(),
            ShortReader::new(&data, 8_192),
            &default_params,
        )
        .unwrap();
        assert_eq!(got_id, expected_id);
        assert_eq!(got_len, size as u64);
        assert_eq!(
            s_shrunk.get(&got_id).unwrap(),
            s_ref.get(&expected_id).unwrap()
        );
    }
}

#[test]
fn store_file_reader_lazy_buffer_small_files_eintr_and_large_prefix_parity() {
    use pqvcs_kernel::chunk::store_file_reader_with_prefix;

    struct ShortEintrReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        calls: usize,
        eintr_count: usize,
    }

    impl io::Read for ShortEintrReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(3) {
                self.eintr_count += 1;
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "synthetic EINTR",
                ));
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

    let param_sets = [
        ChunkerParams::default(),
        ChunkerParams {
            min: 256 << 10,
            avg: 1 << 20,
            max: 4 << 20,
            normalization: 1,
        },
    ];

    // Files strictly under 1 MiB (including 64 KiB boundary) with short reads + EINTR.
    for params in &param_sets {
        for size in [0, 1, 4_096, 64 << 10, (64 << 10) + 1, 256 << 10, MIB - 1] {
            let data = filler(size);
            let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
            let s_reader = MemoryStore::new(HashAlgorithm::Sha384);
            let expected_id = store_file(&s_ref, HashAlgorithm::Sha384, &data, params).unwrap();
            let mut reader = ShortEintrReader {
                data: &data,
                pos: 0,
                step: 1_021,
                calls: 0,
                eintr_count: 0,
            };
            let (got_id, got_len) =
                store_file_reader(&s_reader, HashAlgorithm::Sha384, &mut reader, params).unwrap();
            assert_eq!(got_id, expected_id);
            assert_eq!(got_len, size as u64);
            assert_eq!(
                s_reader.get(&got_id).unwrap(),
                s_ref.get(&expected_id).unwrap()
            );
            if size >= 4_096 {
                assert!(reader.eintr_count > 0);
            }
        }
    }

    // Prefix larger than 64 KiB and larger than 2 * max_size preserves exact parity.
    let small_max_params = ChunkerParams {
        min: 8 << 10,
        avg: 16 << 10,
        max: 32 << 10,
        normalization: 1,
    };
    for (total_size, prefix_len) in [(256 << 10, 128 << 10), (2 * MIB + 333, MIB + (128 << 10))] {
        let data = filler(total_size);
        let (prefix_bytes, tail_bytes) = data.split_at(prefix_len);
        let s_ref = MemoryStore::new(HashAlgorithm::Sha384);
        let s_pref = MemoryStore::new(HashAlgorithm::Sha384);
        let expected_id =
            store_file(&s_ref, HashAlgorithm::Sha384, &data, &small_max_params).unwrap();
        let mut reader = ShortEintrReader {
            data: tail_bytes,
            pos: 0,
            step: 4_099,
            calls: 0,
            eintr_count: 0,
        };
        let (got_id, got_len) = store_file_reader_with_prefix(
            &s_pref,
            HashAlgorithm::Sha384,
            prefix_bytes.to_vec(),
            &mut reader,
            &small_max_params,
        )
        .unwrap();
        assert_eq!(got_id, expected_id);
        assert_eq!(got_len, data.len() as u64);
        assert_eq!(
            s_pref.get(&got_id).unwrap(),
            s_ref.get(&expected_id).unwrap()
        );
        assert_eq!(read_file(&s_pref, &got_id).unwrap(), data);
    }
}
