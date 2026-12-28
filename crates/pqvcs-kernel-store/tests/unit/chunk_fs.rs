//! Chunking and streaming file ingest tests against `FsStore` and `FsStoreBatch`.

use std::io;

use crate::test_dir::TestDir;
use pqvcs_kernel::chunk::{
    read_file, read_file_to_writer, store_file, store_file_reader, ChunkerParams,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::object::{Chunk, FileManifest};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, PreparedObject};
use pqvcs_kernel_store::FsStore;

const MIB: usize = 1024 * 1024;

fn filler(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let bytes = state.to_le_bytes();
        let n = chunk.len().min(bytes.len());
        chunk[..n].copy_from_slice(&bytes[..n]);
    }
    out
}

#[test]
fn chunk_store_file_and_reader_match_memory_store_on_fs_store_and_batch() {
    let data = filler(3 * MIB);
    let params = ChunkerParams::default();

    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let expected_id = store_file(&mem, HashAlgorithm::Sha384, &data, &params).unwrap();
    let expected_manifest_bytes = mem.get(&expected_id).unwrap();

    // FsStore via store_file and store_file_reader.
    let dir_fs = TestDir::new("chunk-fs");
    let fs_store = FsStore::new(dir_fs.path(), HashAlgorithm::Sha384);
    let fs_id = store_file(&fs_store, HashAlgorithm::Sha384, &data, &params).unwrap();
    assert_eq!(fs_id, expected_id);
    assert_eq!(fs_store.get(&fs_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store, &fs_id).unwrap(), data);

    let (reader_id, reader_len) = store_file_reader(
        &fs_store,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &params,
    )
    .unwrap();
    assert_eq!(reader_id, expected_id);
    assert_eq!(reader_len, data.len() as u64);

    // FsStoreBatch via store_file and store_file_reader.
    let dir_batch = TestDir::new("chunk-fs-batch");
    let fs_store_b = FsStore::new(dir_batch.path(), HashAlgorithm::Sha384);
    let batch = fs_store_b.batch();
    let batch_id = store_file(&batch, HashAlgorithm::Sha384, &data, &params).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_id, expected_id);
    assert_eq!(fs_store_b.get(&batch_id).unwrap(), expected_manifest_bytes);
    assert_eq!(read_file(&fs_store_b, &batch_id).unwrap(), data);

    let batch2 = fs_store_b.batch();
    let (batch_reader_id, batch_reader_len) = store_file_reader(
        &batch2,
        HashAlgorithm::Sha384,
        io::Cursor::new(&data),
        &params,
    )
    .unwrap();
    batch2.finish().unwrap();
    assert_eq!(batch_reader_id, expected_id);
    assert_eq!(batch_reader_len, data.len() as u64);
}

#[test]
fn chunk_fs_rejects_mismatched_algorithm_and_reclaims_buffers() {
    let data = filler(2 * MIB);
    let params = ChunkerParams::default();

    let dir = TestDir::new("chunk-alg-mismatch-fs");
    let fs_store = FsStore::new(dir.path(), HashAlgorithm::Sha512);
    assert!(matches!(
        store_file(&fs_store, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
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
        store_file(&batch, HashAlgorithm::Sha384, &data, &params),
        Err(KernelError::InvalidParams(_))
    ));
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

    // Direct put_prepared_batch_reclaim returns cleared buffers on FsStore and FsStoreBatch.
    let dir_reclaim = TestDir::new("chunk-reclaim-fs");
    let fs_reclaim = FsStore::new(dir_reclaim.path(), HashAlgorithm::Sha384);
    let make_prepared = || {
        (0..4usize)
            .map(|i| {
                let encoded = Chunk {
                    content: vec![i as u8 + 1; 4_096],
                }
                .encode()
                .unwrap();
                PreparedObject::prepare(HashAlgorithm::Sha384, encoded).unwrap()
            })
            .collect::<Vec<_>>()
    };
    let (fs_ids, fs_reclaimed) = fs_reclaim
        .put_prepared_batch_reclaim(make_prepared())
        .unwrap();
    assert_eq!(fs_ids.len(), 4);
    assert_eq!(fs_reclaimed.len(), 4);
    assert!(fs_reclaimed
        .iter()
        .all(|b| b.is_empty() && b.capacity() >= 4_096));

    let batch = fs_reclaim.batch();
    let (batch_ids, batch_reclaimed) = batch.put_prepared_batch_reclaim(make_prepared()).unwrap();
    batch.finish().unwrap();
    assert_eq!(batch_ids, fs_ids);
    assert_eq!(batch_reclaimed.len(), 4);
    assert!(batch_reclaimed
        .iter()
        .all(|b| b.is_empty() && b.capacity() >= 4_096));
}

#[test]
fn read_file_and_writer_report_deterministic_errors_on_fs_store() {
    let dir = TestDir::new("chunk-parallel-errors");
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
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
    let mut out = Vec::new();
    let err = read_file_to_writer(&store, &id, &mut out).unwrap_err();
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
